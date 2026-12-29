//! A pod whose cleanup snapshot is over a durable CNI ownership record limit
//! keeps its capture and its own GC fence. It does not withhold the readiness
//! of the node, not even when a restarted node-agent relists it.

use super::*;
use std::convert::Infallible;

use crate::cni::client::send_rpc;
use crate::cni::ownership::{
    load_durable_cni_ownership, reset_cni_ownership_store_for_tests, store_durable_cni_ownership,
};
use crate::ebpf::MockEbpfBackend;
use k8s_openapi::api::core::v1::TCPSocketAction;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;

const NETWORK: &str = "ferrum-mesh";
const RPC_TIMEOUT: Duration = Duration::from_secs(5);

struct ResetOwnershipStore;

impl Drop for ResetOwnershipStore {
    fn drop(&mut self) {
        reset_cni_ownership_store_for_tests();
    }
}

/// An opted-in pod with one TCP readiness probe per port.
fn probed_pod(name: &str, address: &str, probe_ports: std::ops::Range<i32>) -> Pod {
    Pod {
        metadata: ObjectMeta {
            name: Some(name.to_string()),
            namespace: Some("demo".to_string()),
            uid: Some(format!("uid-{name}")),
            labels: Some(
                [("ferrum.io/mesh".to_string(), "enabled".to_string())]
                    .into_iter()
                    .collect(),
            ),
            ..ObjectMeta::default()
        },
        spec: Some(PodSpec {
            containers: probe_ports
                .map(|port| Container {
                    name: format!("app-{port}"),
                    readiness_probe: Some(Probe {
                        tcp_socket: Some(TCPSocketAction {
                            port: IntOrString::Int(port),
                            ..TCPSocketAction::default()
                        }),
                        ..Probe::default()
                    }),
                    ..Container::default()
                })
                .collect(),
            ..PodSpec::default()
        }),
        status: Some(PodStatus {
            pod_ip: Some(address.to_string()),
            ..PodStatus::default()
        }),
    }
}

fn cleanup_with_probe_ports(node_probe_ports: Vec<u16>) -> DurableCniCleanupSnapshot {
    DurableCniCleanupSnapshot {
        attached: true,
        pod_ip: None,
        pod_ip6: None,
        include_ports_cgroup_ids: Vec::new(),
        workload_identity_cgroup_ids: Vec::new(),
        node_probe_ports,
        inbound_redirect_ports: Vec::new(),
    }
}

fn recorded_probe_ports(store: &std::path::Path) -> Vec<(String, Vec<u16>)> {
    load_durable_cni_ownership(store)
        .expect("the store stays readable")
        .into_iter()
        .map(|record| (record.pod_uid, record.cleanup.node_probe_ports))
        .collect()
}

/// Serves `pod` to the ADD metadata read and an empty list to the STATUS probe.
fn kube_client_serving(pod: &Pod) -> Client {
    let pod = serde_json::to_vec(pod).expect("serialize the pod");
    let service = tower::service_fn(move |request: http::Request<kube::client::Body>| {
        let body = if request.uri().path() == "/api/v1/pods" {
            br#"{"apiVersion":"v1","kind":"PodList","metadata":{"resourceVersion":"1"},"items":[]}"#
                .to_vec()
        } else {
            pod.clone()
        };
        async move {
            let response = http::Response::builder()
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(kube::client::Body::from(body))
                .expect("build the response");
            Ok::<_, Infallible>(response)
        }
    });
    Client::new(service, "default")
}

/// A STATUS or GC request, which names no attachment.
fn node_request(verb: RpcVerb, valid_attachments: Vec<CniValidAttachment>) -> CniRpcRequest {
    CniRpcRequest {
        verb,
        network_name: NETWORK.to_string(),
        pod_namespace: String::new(),
        pod_name: String::new(),
        pod_uid: None,
        container_id: String::new(),
        ifname: None,
        netns_path: None,
        valid_attachments,
        pod_ips: Vec::new(),
    }
}

/// An ADD, CHECK or DEL request for one attachment of pod `name`.
fn pod_request(verb: RpcVerb, name: &str) -> CniRpcRequest {
    CniRpcRequest {
        pod_namespace: "demo".to_string(),
        pod_name: name.to_string(),
        pod_uid: Some(format!("uid-{name}")),
        container_id: format!("ctr-{name}"),
        ifname: Some("eth0".to_string()),
        netns_path: Some(format!("/var/run/netns/cni-{name}")),
        ..node_request(verb, Vec::new())
    }
}

/// Send one request over the CNI socket, the way `ferrum-cni` does.
async fn call(socket: &str, request: CniRpcRequest) -> CniRpcResponse {
    let socket = socket.to_string();
    tokio::task::spawn_blocking(move || {
        let deadline = Instant::now() + RPC_TIMEOUT;
        loop {
            match send_rpc(&socket, &request, RPC_TIMEOUT) {
                Ok(response) => return response,
                // The listener task may still be publishing its socket.
                Err(_) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(error) => panic!("the CNI request was not answered: {error}"),
            }
        }
    })
    .await
    .expect("the CNI client thread finishes")
}

/// A node whose previous node-agent recorded pod `wide` while its snapshot still
/// fitted one record.
struct Host {
    dir: tempfile::TempDir,
    config: NodeAgentConfig,
    registry: std::path::PathBuf,
    socket: String,
    store: std::path::PathBuf,
    _veth: crate::ebpf::veth::tests::TestOverrideGuard,
    _reset: ResetOwnershipStore,
    // The store is process-global. Dropped last, after the reset.
    _store_lock: std::sync::MutexGuard<'static, ()>,
}

impl Host {
    fn new() -> Self {
        let store_lock = super::tests::lock_cni_ownership_tests();
        let dir = tempfile::tempdir().expect("tempdir");
        for name in ["wide", "other"] {
            let cgroup = dir.path().join(format!("cgroup/kubepods/poduid-{name}"));
            std::fs::create_dir_all(cgroup).expect("create the pod cgroup");
        }
        let registry = dir.path().join("registry");
        std::fs::create_dir(&registry).expect("create the pod registry");
        let socket = dir.path().join("agent.sock").to_string_lossy().to_string();
        let store = ownership_store_path_for_socket(&socket).expect("absolute socket path");
        store_durable_cni_ownership(
            &store,
            &[DurableCniOwnershipRecord {
                network_name: NETWORK.to_string(),
                container_id: "ctr-wide".to_string(),
                ifname: "eth0".to_string(),
                pod_uid: "uid-wide".to_string(),
                cleanup: cleanup_with_probe_ports(vec![8080]),
            }],
        )
        .expect("seed the store");

        let mut capture_config = CaptureConfig::explicit(15006, 15001);
        capture_config.mode = CaptureMode::Ebpf;
        let config = NodeAgentConfig {
            node_name: "test-node".to_string(),
            capture_config,
            cgroup_root: dir.path().join("cgroup").to_string_lossy().to_string(),
            bpf_fs_path: "/nonexistent".to_string(),
            fallback_mode: FallbackMode::Fail,
            excluded_namespaces: HashSet::new(),
            capture_contract: CaptureContract::local_pod_defaults(),
            trust_domain: "cluster.local".to_string(),
            node_waypoint_pod_registry_dir: Some(registry.clone()),
        };
        Self {
            dir,
            config,
            registry,
            socket,
            store,
            _veth: crate::ebpf::veth::tests::TestOverrideGuard::new("veth_test"),
            _reset: ResetOwnershipStore,
            _store_lock: store_lock,
        }
    }

    /// Run a restarted node-agent that relists pod `wide`, now with 65 probe
    /// ports, and await `requests` once the node is ready.
    fn run_restarted_agent(&self, requests: impl Future<Output = ()>) {
        let wide = probed_pod("wide", "10.0.0.21", 9000..9065);
        let other = probed_pod("other", "10.0.0.22", 9000..9001);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("build the runtime");
        runtime.block_on(async {
            let mut backend = MockEbpfBackend::default();
            let metrics = Arc::new(NodeAgentMetrics::default());
            initialize_backend(&mut backend, &self.config, metrics.as_ref()).expect("initialize");
            let mut owner = InitializedBackendOwner::borrowed(&mut backend, false);
            let startup_ready = Arc::new(AtomicBool::new(false));
            let (shutdown_tx, _shutdown_rx) =
                crate::overload::ShutdownSender::channel(Duration::from_secs(30));
            let relist = futures_util::stream::iter(vec![
                Ok(Event::Init),
                Ok(Event::InitApply(wide)),
                Ok(Event::InitDone),
            ])
            .chain(futures_util::stream::pending());

            let run = run_with_pod_stream(
                &mut owner,
                &self.config,
                metrics.clone(),
                &shutdown_tx,
                startup_ready.clone(),
                CniListenerConfig {
                    enabled: true,
                    socket_path: self.socket.clone(),
                },
                Some(kube_client_serving(&other)),
                None,
                IngressTopologyApplication {
                    topology_ready: true,
                    datapath_published: true,
                },
                Some("generation-1".to_string()),
                None,
                relist,
                std::iter::empty(),
            );
            let requests = async {
                let ready = tokio::time::timeout(RPC_TIMEOUT, async {
                    while !startup_ready.load(Ordering::Acquire) {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                })
                .await;
                assert!(
                    ready.is_ok(),
                    "the relisted pod must not withhold readiness"
                );
                assert!(self.registry.join(".udp-registry-synced").is_file());
                assert_eq!(metrics.snapshot().attach_errors, 0);
                requests.await;
                shutdown_tx.shutdown();
            };
            let (result, ()) = tokio::join!(run, requests);
            result.expect("the node-agent loop shuts down cleanly");
        });
    }

    async fn assert_ok(&self, request: CniRpcRequest) {
        let label = format!("{:?} {}", request.verb, request.pod_name);
        assert_eq!(
            call(&self.socket, request).await,
            CniRpcResponse::Ok,
            "{label}"
        );
    }

    /// GC may not tear pod `wide` down from its outdated snapshot.
    async fn assert_gc_keeps_wide(&self, valid_attachments: Vec<CniValidAttachment>) {
        let response = call(&self.socket, node_request(RpcVerb::Gc, valid_attachments)).await;
        assert!(
            matches!(&response, CniRpcResponse::Error { reason }
                if reason.contains("cleanup for 1 stale")),
            "{response:?}"
        );
    }
}

#[test]
fn relisted_pod_over_an_ownership_limit_keeps_the_node_ready() {
    let host = Host::new();
    host.run_restarted_agent(async {
        for request in [
            node_request(RpcVerb::Status, Vec::new()),
            pod_request(RpcVerb::Check, "wide"),
            pod_request(RpcVerb::Add, "other"),
        ] {
            host.assert_ok(request).await;
        }
        let both: [(String, Vec<u16>); 2] = [
            ("uid-other".to_string(), vec![9000]),
            ("uid-wide".to_string(), vec![8080]),
        ];
        assert_eq!(recorded_probe_ports(&host.store), both);

        host.assert_gc_keeps_wide(vec![CniValidAttachment {
            container_id: "ctr-other".to_string(),
            ifname: "eth0".to_string(),
        }])
        .await;
        assert_eq!(recorded_probe_ports(&host.store), both);

        for (verb, name) in [
            (RpcVerb::Check, "wide"),
            (RpcVerb::Del, "wide"),
            (RpcVerb::Check, "other"),
        ] {
            host.assert_ok(pod_request(verb, name)).await;
        }
        assert_eq!(recorded_probe_ports(&host.store), both[..1]);
    });
}

#[test]
fn claims_restored_after_the_relist_are_checked_before_gc() {
    let host = Host::new();
    // Opening a Unix socket as a file fails with an I/O error, also for root.
    // It is moved into place, because the store path can be too long to bind.
    let saved = host.dir.path().join("saved-store");
    std::fs::rename(&host.store, &saved).expect("set the store aside");
    let blocker = host.dir.path().join("blocker.sock");
    let _blocker = std::os::unix::net::UnixListener::bind(&blocker).expect("bind the blocker");
    std::fs::rename(&blocker, &host.store).expect("block the store");

    host.run_restarted_agent(async {
        let status = node_request(RpcVerb::Status, Vec::new());
        let response = call(&host.socket, status).await;
        assert!(
            matches!(&response, CniRpcResponse::Error { reason }
                if reason.contains("ownership state is unavailable")),
            "{response:?}"
        );

        // The GC request itself loads the store again.
        std::fs::rename(&saved, &host.store).expect("repair the store");
        host.assert_gc_keeps_wide(Vec::new()).await;
        let recorded: [(String, Vec<u16>); 1] = [("uid-wide".to_string(), vec![8080])];
        assert_eq!(recorded_probe_ports(&host.store), recorded);
        host.assert_ok(pod_request(RpcVerb::Check, "wide")).await;
    });
}

#[test]
fn restored_claim_is_kept_from_gc_until_its_refresh_is_written() {
    use crate::tls::private_file::{PrivateFileFault, inject_private_file_fault_for_tests};

    let host = Host::new();
    let mut backend = MockEbpfBackend::default();
    let metrics = NodeAgentMetrics::default();
    let uid = "uid-wide";
    let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
    pod_states.insert(
        uid.to_string(),
        pod_attachment_state_from_cleanup(uid, &cleanup_with_probe_ports(vec![9000])),
    );
    configure_cni_ownership_store(Some(host.store.clone()));

    let fault = inject_private_file_fault_for_tests(PrivateFileFault::Sync);
    rehydrate_cni_owned_attachments(&pod_states).expect("the load itself succeeds");
    let mut gc = || {
        apply_cni_gc(
            &mut backend,
            &pod_states,
            &host.config,
            &metrics,
            NETWORK,
            &[],
        )
    };
    assert!(matches!(gc(), CniRpcResponse::Error { .. }));
    assert!(pod_states.contains_key(uid));
    assert!(!has_failed_pod_enrollment_attempt(&pod_state_key(
        &pod_states,
        uid
    )));

    fault.disarm();
    retry_cni_ownership_over_limit(&pod_states);
    let recorded: [(String, Vec<u16>); 1] = [(uid.to_string(), vec![9000])];
    assert_eq!(recorded_probe_ports(&host.store), recorded);
    assert_eq!(gc(), CniRpcResponse::Ok);
    assert!(pod_states.is_empty());
}

#[test]
fn ownership_over_a_limit_is_retried_without_a_failed_enrollment() {
    let _store_lock = super::tests::lock_cni_ownership_tests();
    let _reset = ResetOwnershipStore;
    let dir = tempfile::tempdir().expect("tempdir");
    let store = dir.path().join("cni-owned-attachments.test.v2");
    configure_cni_ownership_store(Some(store.clone()));

    let uid = "uid-retried";
    let pod_states: DashMap<String, PodAttachmentState> = DashMap::new();
    pod_states.insert(
        uid.to_string(),
        pod_attachment_state_from_cleanup(uid, &cleanup_with_probe_ports(vec![8080])),
    );
    let set_probe_ports = |ports: Vec<u16>| {
        pod_states
            .get_mut(uid)
            .expect("the pod stays tracked")
            .node_probe_ports = ports;
    };
    let state_key = pod_state_key(&pod_states, uid);
    let over_limit = || CNI_OWNERSHIP_OVER_LIMIT.contains_key(&state_key);
    let recorded = |ports: Vec<u16>| vec![(uid.to_string(), ports)];
    remember_cni_owned_attachment(&pod_states, uid, NETWORK, "ctr-retried", "eth0")
        .expect("record the attachment");

    set_probe_ports((9000..9065).collect());
    let (refreshed, logs) = crate::modes::tests::capture_logs(|| {
        let refreshed = refresh_cni_owned_cleanup_snapshot(&pod_states, uid);
        retry_cni_ownership_over_limit(&pod_states);
        refreshed
    });
    assert_eq!(refreshed, Ok(()));
    assert!(over_limit());
    assert!(!has_failed_pod_enrollment_attempt(&state_key));
    assert_eq!(recorded_probe_ports(&store), recorded(vec![8080]));
    assert_eq!(
        logs.matches("Pod does not fit one durable CNI ownership record")
            .count(),
        1,
        "{logs}"
    );

    // The snapshot fits again, but the store cannot be written.
    set_probe_ports(vec![9000]);
    let blocked_parent = dir.path().join("not-a-directory");
    std::fs::write(&blocked_parent, b"").expect("create a file");
    configure_cni_ownership_store(Some(blocked_parent.join("store")));
    retry_cni_ownership_over_limit(&pod_states);
    assert!(
        over_limit(),
        "a failed write keeps the pod in the retry set"
    );

    configure_cni_ownership_store(Some(store.clone()));
    retry_cni_ownership_over_limit(&pod_states);
    assert!(!over_limit());
    assert_eq!(recorded_probe_ports(&store), recorded(vec![9000]));

    let claims: Vec<String> = cni_owned_claims_for_pod(&pod_states, uid)
        .into_iter()
        .map(|(key, _)| key)
        .collect();
    forget_cni_owned_claims(&pod_states, &claims).expect("release the attachment");
}
